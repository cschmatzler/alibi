use super::{ScopedTransaction, SeaOrmStore, map_db_err};
use crate::schema::{AuthSchema, SeaOrmVerificationModel};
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
use sea_orm::{
    ActiveModelTrait, ActiveValue, ColumnTrait, ConnectionTrait, DbBackend, EntityTrait,
    IdenStatic, Iterable, QueryFilter, QueryOrder, QuerySelect, QueryTrait, UpdateMany,
};

fn field_storage(backend: DbBackend) -> AdapterFieldStorage {
    AdapterFieldStorage {
        native_json: backend == DbBackend::Postgres,
        native_arrays: false,
        native_dates: backend != DbBackend::Sqlite,
        native_booleans: backend == DbBackend::Postgres,
    }
}

impl<S> SeaOrmStore<S>
where
    S: AuthSchema,
    S::Verification: SeaOrmVerificationModel,
{
    async fn stage_verification_fields<C: ConnectionTrait>(
        &self,
        connection: &C,
        active: &mut <S::Verification as SeaOrmVerificationModel>::ActiveModel,
        fields: FieldValues,
        create: bool,
    ) -> AuthResult<Vec<<S::Verification as SeaOrmVerificationModel>::Column>> {
        let backend = connection.get_database_backend();
        let fields = self
            .config()
            .verification
            .prepare_additional_fields(fields, create, field_storage(backend))
            .await?;
        let bindings = S::Verification::additional_field_bindings(&fields, backend)?;
        let mut columns = Vec::with_capacity(bindings.len());
        for (column, value) in bindings {
            let value = crate::additional_fields::prepare_value(connection, &column, value).await?;
            S::Verification::set_additional_field(active, column, value, backend)?;
            columns.push(column);
        }
        Ok(columns)
    }

    async fn stage_verification_update(
        &self,
        mut query: UpdateMany<<S::Verification as SeaOrmVerificationModel>::Entity>,
        fields: FieldValues,
    ) -> AuthResult<UpdateMany<<S::Verification as SeaOrmVerificationModel>::Entity>> {
        let mut active = <S::Verification as SeaOrmVerificationModel>::ActiveModel::default();
        let columns = self
            .stage_verification_fields(self.scoped_connection(), &mut active, fields, false)
            .await?;
        for column in columns {
            if let ActiveValue::Set(value) = active.get(column) {
                query = query.col_expr(column, sea_orm::sea_query::Expr::value(value));
            }
        }
        Ok(query)
    }

    async fn verification_snapshot(
        &self,
        model: &S::Verification,
        config: &VerificationConfig,
    ) -> AuthResult<VerificationSnapshot> {
        VerificationSnapshot::from_adapter_model(
            model,
            config,
            Some(field_storage(
                self.scoped_connection().get_database_backend(),
            )),
        )
        .await
    }

    pub(crate) async fn create_verification_record_with_connection<C: ConnectionTrait>(
        &self,
        connection: &C,
        tx: Option<&ScopedTransaction>,
        mut data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        let hook_context = self.hook_context(tx);
        let config = self
            .config()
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
                    .generated_entity_id::<<S::Verification as SeaOrmVerificationModel>::Entity, _>(
                        connection,
                        "verification",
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
                let column = <<S::Verification as SeaOrmVerificationModel>::Entity as EntityTrait>::Column::iter()
                    .find(|column| column.as_str() == updated.as_str())
                    .ok_or_else(|| AuthError::internal("the verification update timestamp binding has no column"))?;
                active.set(
                    column,
                    crate::schema::timestamp_value(column, data.updated_at),
                );
            } else if data.updated_at != data.created_at {
                return Err(AuthError::internal(
                    "the verification schema cannot preserve a distinct update timestamp",
                ));
            }
            _ = self
                .stage_verification_fields(connection, &mut active, data.additional_fields, true)
                .await?;
            let model = active.insert(connection).await.map_err(map_db_err)?;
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

    async fn create_verification_with_connection<C: ConnectionTrait>(
        &self,
        connection: &C,
        tx: Option<&ScopedTransaction>,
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
            .generated_entity_id::<<S::Verification as SeaOrmVerificationModel>::Entity, _>(
                connection,
                "verification",
                S::Verification::id_column(),
            )
            .await?;
        let id = generated_id
            .as_deref()
            .map(S::Verification::parse_id)
            .transpose()?;
        let mut active = S::Verification::new_active(id, verification, Utc::now());
        _ = self
            .stage_verification_fields(connection, &mut active, FieldValues::new(), true)
            .await?;
        let verification = active.insert(connection).await.map_err(map_db_err)?;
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
        tx: &ScopedTransaction,
        verification: CreateVerification,
    ) -> AuthResult<S::Verification> {
        self.create_verification_with_connection(tx, Some(tx), verification)
            .await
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
        let transaction = self.scoped_connection().begin_immediate().await?;
        let outcome = self
            .consume_generation_in(&transaction, identifier, expected_value, projection)
            .await;
        let consumed = match outcome {
            Ok(consumed) => {
                transaction.commit().await.map_err(map_db_err)?;
                consumed
            }
            Err(error) => {
                transaction.rollback().await.map_err(map_db_err)?;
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
        transaction: &ScopedTransaction,
        identifier: &str,
        expected_value: Option<&str>,
        projection: Option<&VerificationConfig>,
    ) -> AuthResult<Option<(S::Verification, Option<VerificationSnapshot>)>> {
        let Some(model) = <S::Verification as SeaOrmVerificationModel>::Entity::find()
            .filter(S::Verification::identifier_column().eq(identifier))
            .order_by_desc(S::Verification::created_at_column())
            .lock_exclusive()
            .one(transaction)
            .await
            .map_err(map_db_err)?
        else {
            return Ok(None);
        };
        if expected_value.is_some_and(|expected| model.value() != expected) {
            return Ok(None);
        }
        let storage = Some(field_storage(transaction.get_database_backend()));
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
        let id = S::Verification::parse_id(model.id().as_ref())?;
        _ = <S::Verification as SeaOrmVerificationModel>::Entity::delete_many()
            .filter(S::Verification::identifier_column().eq(identifier))
            // Remove stale generations before spending the selected row.
            .filter(S::Verification::id_column().ne(id.clone()))
            // An insert after the selected generation remains available.
            .filter(
                S::Verification::created_at_column().lte(crate::schema::timestamp_value(
                    S::Verification::created_at_column(),
                    model.created_at(),
                )),
            )
            .exec(transaction)
            .await
            .map_err(map_db_err)?;
        let deleted = <S::Verification as SeaOrmVerificationModel>::Entity::delete_many()
            .filter(S::Verification::id_column().eq(id))
            .filter(S::Verification::value_column().eq(model.value()))
            .exec(transaction)
            .await
            .map_err(map_db_err)?;
        if deleted.rows_affected != 1 {
            return Ok(None);
        }
        let snapshot = match projection {
            Some(config) => {
                Some(VerificationSnapshot::from_adapter_model(&model, config, storage).await?)
            }
            None => None,
        };
        Ok(Some((model, snapshot)))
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
        let expired = || {
            let mut condition =
                sea_orm::Condition::all().add(S::Verification::expires_at_column().lt(
                    crate::schema::timestamp_value(S::Verification::expires_at_column(), deadline),
                ));
            if let Some(identifier) = identifier {
                condition = condition.add(S::Verification::identifier_column().eq(identifier));
            }
            condition
        };
        let snapshots = super::select_limited(
            <S::Verification as SeaOrmVerificationModel>::Entity::find().filter(expired()),
            self.scoped_connection(),
            self.find_many_limit(),
        )
        .await?;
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
        let deleted = <S::Verification as SeaOrmVerificationModel>::Entity::delete_many()
            .filter(expired())
            .exec(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
        for model in &snapshots {
            for hook in self.hooks() {
                hook.after_delete_verification(model, &hook_context).await?;
            }
        }
        usize::try_from(deleted.rows_affected)
            .map_err(|_error| AuthError::internal("Verification cleanup count overflow"))
    }
}

#[async_trait]
impl<S> VerificationStore<S> for SeaOrmStore<S>
where
    S: AuthSchema + Send + Sync,
    S::Verification: SeaOrmVerificationModel,
{
    fn verification_field_storage(&self) -> Option<AdapterFieldStorage> {
        Some(field_storage(
            self.scoped_connection().get_database_backend(),
        ))
    }

    async fn create_verification_record(
        &self,
        data: VerificationCreation,
        publication: VerificationPublication,
    ) -> AuthResult<Option<VerificationSnapshot>> {
        self.create_verification_record_with_connection(
            self.scoped_connection(),
            None,
            data,
            publication,
        )
        .await
    }

    async fn create_verification(
        &self,
        verification: CreateVerification,
    ) -> AuthResult<S::Verification> {
        self.create_verification_with_connection(self.scoped_connection(), None, verification)
            .await
    }

    async fn get_verification(
        &self,
        identifier: &str,
        value: &str,
    ) -> AuthResult<Option<S::Verification>> {
        <S::Verification as SeaOrmVerificationModel>::Entity::find()
            .filter(
                <S::Verification as SeaOrmVerificationModel>::identifier_column().eq(identifier),
            )
            .filter(<S::Verification as SeaOrmVerificationModel>::value_column().eq(value))
            .filter(
                <S::Verification as SeaOrmVerificationModel>::expires_at_column().gt(
                    crate::schema::timestamp_value(
                        S::Verification::expires_at_column(),
                        Utc::now(),
                    ),
                ),
            )
            .order_by_desc(S::Verification::created_at_column())
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }

    async fn get_verification_by_value(&self, value: &str) -> AuthResult<Option<S::Verification>> {
        <S::Verification as SeaOrmVerificationModel>::Entity::find()
            .filter(<S::Verification as SeaOrmVerificationModel>::value_column().eq(value))
            .filter(
                <S::Verification as SeaOrmVerificationModel>::expires_at_column().gt(
                    crate::schema::timestamp_value(
                        S::Verification::expires_at_column(),
                        Utc::now(),
                    ),
                ),
            )
            .order_by_desc(S::Verification::created_at_column())
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }

    async fn get_verification_by_identifier(
        &self,
        identifier: &str,
    ) -> AuthResult<Option<S::Verification>> {
        <S::Verification as SeaOrmVerificationModel>::Entity::find()
            .filter(
                <S::Verification as SeaOrmVerificationModel>::identifier_column().eq(identifier),
            )
            .filter(
                <S::Verification as SeaOrmVerificationModel>::expires_at_column().gt(
                    crate::schema::timestamp_value(
                        S::Verification::expires_at_column(),
                        Utc::now(),
                    ),
                ),
            )
            .order_by_desc(S::Verification::created_at_column())
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)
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
        <S::Verification as SeaOrmVerificationModel>::Entity::find()
            .filter(S::Verification::identifier_column().eq(identifier))
            .order_by_desc(S::Verification::created_at_column())
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)
    }

    async fn list_verifications_by_identifier(
        &self,
        identifier: &str,
        limit: u32,
        offset: u32,
    ) -> AuthResult<Vec<S::Verification>> {
        <S::Verification as SeaOrmVerificationModel>::Entity::find()
            .filter(S::Verification::identifier_column().eq(identifier))
            .order_by_desc(S::Verification::created_at_column())
            .order_by_desc(S::Verification::id_column())
            .limit(u64::from(limit))
            .offset(u64::from(offset))
            .all(self.scoped_connection())
            .await
            .map_err(map_db_err)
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
        let Some(model) = <S::Verification as SeaOrmVerificationModel>::Entity::find()
            .filter(S::Verification::identifier_column().eq(identifier))
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?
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
        _ = <S::Verification as SeaOrmVerificationModel>::Entity::delete_many()
            .filter(S::Verification::identifier_column().eq(identifier))
            .exec(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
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
        let mut query = <S::Verification as SeaOrmVerificationModel>::Entity::update_many()
            .filter(S::Verification::id_column().eq(parsed_id.clone()))
            .filter(S::Verification::value_column().eq(expected_value))
            .col_expr(
                updated_at_column,
                sea_orm::sea_query::Expr::value(crate::schema::timestamp_value(
                    updated_at_column,
                    Utc::now(),
                )),
            );
        if let Some(value_2) = update.value {
            query = query.col_expr(
                S::Verification::value_column(),
                sea_orm::sea_query::Expr::value(value_2),
            );
        }
        if let Some(expires_at_2) = update.expires_at {
            query = query.col_expr(
                S::Verification::expires_at_column(),
                sea_orm::sea_query::Expr::value(crate::schema::timestamp_value(
                    S::Verification::expires_at_column(),
                    expires_at_2,
                )),
            );
        }
        let mut query = self
            .stage_verification_update(query, update.additional_fields)
            .await?;
        let backend = self.scoped_connection().get_database_backend();
        let model = if backend == sea_orm::DbBackend::MySql {
            let select = <S::Verification as SeaOrmVerificationModel>::Entity::find()
                .filter(S::Verification::id_column().eq(parsed_id));
            super::mysql_snapshot::update(
                self.scoped_connection(),
                select
                    .clone()
                    .filter(S::Verification::value_column().eq(expected_value)),
                select,
                query,
            )
            .await?
        } else {
            if !matches!(
                backend,
                sea_orm::DbBackend::Sqlite | sea_orm::DbBackend::Postgres
            ) {
                return Err(AuthError::NotImplemented(
                    "Atomic verification updates do not support this database backend".into(),
                ));
            }
            // RETURNING captures the winning snapshot before another mutation.
            let returning = sea_orm::sea_query::Query::returning().exprs(
                <<S::Verification as SeaOrmVerificationModel>::Entity as EntityTrait>::Column::iter()
                    .map(|column| column.select_as(column.into_returning_expr(backend))),
            );
            _ = QueryTrait::query(&mut query).returning(returning);
            <S::Verification as SeaOrmVerificationModel>::Entity::find()
                .from_raw_sql(query.build(backend))
                .one(self.scoped_connection())
                .await
                .map_err(map_db_err)?
        };
        let Some(model) = model else {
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
        let config = self.config().verification.adapter_config_for(&fields);
        let (encoded, digest) =
            verification_reservation_id(logical_identifier, &self.config().advanced.database);
        let id = S::Verification::parse_reservation_id(&encoded, digest)?;
        let mut active = S::Verification::new_active(Some(id.clone()), verification, Utc::now());
        _ = self
            .stage_verification_fields(self.scoped_connection(), &mut active, fields, true)
            .await?;
        let insert = active.insert(self.scoped_connection()).await;
        match insert {
            Ok(model) => {
                _ = self.verification_snapshot(&model, &config).await?;
                Ok(Some(model))
            }
            Err(error) => {
                if <S::Verification as SeaOrmVerificationModel>::Entity::find()
                    .filter(S::Verification::id_column().eq(id))
                    .one(self.scoped_connection())
                    .await
                    .map_err(map_db_err)?
                    .is_some()
                {
                    Ok(None)
                } else {
                    Err(map_db_err(error))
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
            .config()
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
        let mut query = <S::Verification as SeaOrmVerificationModel>::Entity::update_many()
            .filter(S::Verification::identifier_column().eq(identifier));
        let updated_at = S::Verification::updated_at_column().ok_or_else(|| {
            AuthError::NotImplemented(
                "Verification update snapshots require an updatedAt column".into(),
            )
        })?;
        query = query.col_expr(
            updated_at,
            sea_orm::sea_query::Expr::value(crate::schema::timestamp_value(updated_at, Utc::now())),
        );
        if let Some(value) = admitted.value {
            query = query.col_expr(
                S::Verification::value_column(),
                sea_orm::sea_query::Expr::value(value),
            );
        }
        if let Some(expires) = admitted.expires_at {
            query = query.col_expr(
                S::Verification::expires_at_column(),
                sea_orm::sea_query::Expr::value(crate::schema::timestamp_value(
                    S::Verification::expires_at_column(),
                    expires,
                )),
            );
        }
        let mut query = self
            .stage_verification_update(query, admitted.additional_fields)
            .await?;
        let backend = self.scoped_connection().get_database_backend();
        let model = if backend == sea_orm::DbBackend::MySql {
            if query
                .exec(self.scoped_connection())
                .await
                .map_err(map_db_err)?
                .rows_affected
                == 0
            {
                None
            } else {
                <S::Verification as SeaOrmVerificationModel>::Entity::find()
                    .filter(S::Verification::identifier_column().eq(identifier))
                    .one(self.scoped_connection())
                    .await
                    .map_err(map_db_err)?
            }
        } else {
            if !matches!(
                backend,
                sea_orm::DbBackend::Sqlite | sea_orm::DbBackend::Postgres
            ) {
                return Err(AuthError::NotImplemented(
                    "Verification update snapshots do not support this database backend".into(),
                ));
            }
            let returning = sea_orm::sea_query::Query::returning().exprs(
                <<S::Verification as SeaOrmVerificationModel>::Entity as EntityTrait>::Column::iter()
                    .map(|column| column.select_as(column.into_returning_expr(backend))),
            );
            _ = QueryTrait::query(&mut query).returning(returning);
            <S::Verification as SeaOrmVerificationModel>::Entity::find()
                .from_raw_sql(query.build(backend))
                .one(self.scoped_connection())
                .await
                .map_err(map_db_err)?
        };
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
        let verification_id = <S::Verification as SeaOrmVerificationModel>::parse_id(id)?;
        let verification = <S::Verification as SeaOrmVerificationModel>::Entity::find()
            .filter(
                <S::Verification as SeaOrmVerificationModel>::id_column()
                    .eq(verification_id.clone()),
            )
            .one(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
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
        _ = <S::Verification as SeaOrmVerificationModel>::Entity::delete_many()
            .filter(<S::Verification as SeaOrmVerificationModel>::id_column().eq(verification_id))
            .exec(self.scoped_connection())
            .await
            .map_err(map_db_err)?;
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

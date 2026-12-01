use super::{
    MssqlStore, filter,
    values::{
        Bindings, Value, id, iso, optional_boolean, optional_integer, optional_timestamp, required,
    },
};
use crate::mssql::{MssqlComparison as Compare, MssqlFilter, MssqlRelation, Row, ToSql};
use alibi_core::{
    AuthError, AuthResult, CreateTwoFactor, TwoFactor, UpdateTwoFactor, store::TwoFactorStore,
    utils::json::JsValue,
};
use alibi_schema_registry::{MSSQL_TWO_FACTOR_SCHEMA, MSSQL_TWO_FACTOR_SERIAL_SCHEMA};
use async_trait::async_trait;
use chrono::{DateTime, Utc};

const TABLE: &str = "twoFactor";
const COUNT: &str = "failed_verification_count";
const LOCK: &str = "locked_until";

impl MssqlStore {
    /// Install the default SQL Server Two Factor schema after the core schema.
    pub async fn migrate_two_factor(&self) -> AuthResult<()> {
        let sql = if self.config.advanced.database.serial_ids() {
            MSSQL_TWO_FACTOR_SERIAL_SCHEMA
        } else {
            MSSQL_TWO_FACTOR_SCHEMA
        };
        self.database.apply_schema_asset(sql).await
    }

    fn factor(&self) -> MssqlRelation<'_> {
        let table = self
            .config
            .advanced
            .database
            .two_factor
            .as_ref()
            .map_or(TABLE, |mapping| mapping.table_name.as_str());
        MssqlRelation {
            table,
            schema: None,
            id: self.factor_column("id"),
        }
    }

    fn factor_column<'a>(&'a self, name: &'a str) -> &'a str {
        if let Some(column) = self
            .config
            .advanced
            .database
            .two_factor
            .as_ref()
            .and_then(|mapping| mapping.columns.get(name))
        {
            return column;
        }
        match name {
            "backup_codes" => "backupCodes",
            "user_id" => "userId",
            COUNT => "failedVerificationCount",
            LOCK => "lockedUntil",
            name => name,
        }
    }

    #[expect(
        clippy::as_conversions,
        clippy::cast_precision_loss,
        reason = "Factor counters use JavaScript Number output"
    )]
    fn decode_factor(&self, row: Row) -> AuthResult<TwoFactor> {
        let column = |name| self.factor_column(name);
        Ok(TwoFactor {
            id: id(&row, column("id"))?,
            secret: required::<&str>(&row, column("secret"))?.to_owned(),
            backup_codes: required::<&str>(&row, column("backup_codes"))?.to_owned(),
            user_id: id(&row, column("user_id"))?,
            verified: optional_boolean(&row, column("verified"))?,
            failed_verification_count: optional_integer(&row, column(COUNT))?
                .map(|value| value as f64),
            locked_until: optional_timestamp(&row, column(LOCK))?,
        })
    }

    async fn read_factor(&self, column: &str, value: &str) -> AuthResult<Option<TwoFactor>> {
        let scope = [(self.factor_column(column), Compare::Equal(&value))];
        self.factor()
            .find_many(
                &mut self.database.connect().await?,
                &[],
                filter(&scope),
                None,
                Some(1),
                None,
            )
            .await?
            .pop()
            .map(|row| self.decode_factor(row))
            .transpose()
    }

    async fn patch_factor(
        &self,
        scope: MssqlFilter<'_>,
        set: &[(&str, &dyn ToSql)],
        increment: &[(&str, &dyn ToSql)],
    ) -> AuthResult<Option<TwoFactor>> {
        self.factor()
            .increment_one(&mut self.database.connect().await?, scope, set, increment)
            .await?
            .map(|row| self.decode_factor(row))
            .transpose()
    }
}

#[async_trait]
impl TwoFactorStore for MssqlStore {
    async fn create_two_factor(&self, data: CreateTwoFactor) -> AuthResult<TwoFactor> {
        let mut bindings = Bindings::default();
        if let Some(id) = self.new_id(TABLE)? {
            bindings.text(self.factor_column("id"), Some(id));
        }
        bindings.text(self.factor_column("user_id"), Some(data.user_id));
        bindings.text(self.factor_column("secret"), Some(data.secret));
        bindings.text(self.factor_column("backup_codes"), Some(data.backup_codes));
        bindings.text(self.factor_column(LOCK), data.locked_until.map(iso));
        bindings.native(
            self.factor_column("verified"),
            &data.verified.map_or(JsValue::Null, JsValue::Bool),
        )?;
        bindings.native(
            self.factor_column(COUNT),
            &data
                .failed_verification_count
                .map_or(JsValue::Null, JsValue::Number),
        )?;
        self.decode_factor(
            self.factor()
                .insert(&mut self.database.connect().await?, &bindings.parameters())
                .await?,
        )
    }

    async fn get_two_factor_by_user_id(&self, user: &str) -> AuthResult<Option<TwoFactor>> {
        self.read_factor("user_id", user).await
    }

    async fn update_two_factor_backup_codes(
        &self,
        user: &str,
        codes: &str,
    ) -> AuthResult<TwoFactor> {
        let scope = [(self.factor_column("user_id"), Compare::Equal(&user))];
        self.patch_factor(
            filter(&scope),
            &[(self.factor_column("backup_codes"), &codes)],
            &[],
        )
        .await?
        .ok_or_else(|| AuthError::not_found("Two-factor settings not found"))
    }

    async fn delete_two_factor(&self, user: &str) -> AuthResult<()> {
        let scope = [(self.factor_column("user_id"), Compare::Equal(&user))];
        _ = self
            .factor()
            .delete_many(&mut self.database.connect().await?, filter(&scope))
            .await?;
        Ok(())
    }

    async fn update_two_factor(
        &self,
        id: &str,
        update: UpdateTwoFactor,
    ) -> AuthResult<Option<TwoFactor>> {
        let mut bindings = Bindings::default();
        for (column, value) in [
            ("secret", update.secret),
            ("backup_codes", update.backup_codes),
        ] {
            if value.is_some() {
                bindings.text(self.factor_column(column), value);
            }
        }
        if let Some(value) = update.verified {
            bindings.boolean(self.factor_column("verified"), value);
        }
        let parameters = bindings.parameters();
        if parameters.is_empty() {
            return self.read_factor("id", id).await;
        }
        let scope = [(self.factor().id, Compare::Equal(&id))];
        self.patch_factor(filter(&scope), &parameters, &[]).await
    }

    async fn increment_two_factor_failure(&self, id: &str) -> AuthResult<Option<TwoFactor>> {
        let scope = [(self.factor().id, Compare::Equal(&id))];
        self.patch_factor(filter(&scope), &[], &[(self.factor_column(COUNT), &1_i32)])
            .await
    }

    async fn set_two_factor_lock_if_count_at_least(
        &self,
        id: &str,
        threshold: f64,
        until: DateTime<Utc>,
    ) -> AuthResult<Option<TwoFactor>> {
        let threshold = Value::number(threshold)?;
        let until = iso(until);
        let scope = [
            (self.factor().id, Compare::Equal(&id)),
            (
                self.factor_column(COUNT),
                Compare::GreaterOrEqual(&threshold),
            ),
        ];
        self.patch_factor(filter(&scope), &[(self.factor_column(LOCK), &until)], &[])
            .await
    }

    async fn clear_expired_two_factor_lock(
        &self,
        id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<TwoFactor>> {
        let now = iso(now);
        let scope = [
            (self.factor().id, Compare::Equal(&id)),
            (self.factor_column(LOCK), Compare::LessOrEqual(&now)),
        ];
        self.patch_factor(
            filter(&scope),
            &[
                (self.factor_column(COUNT), &0_i32),
                (self.factor_column(LOCK), &Option::<String>::None),
            ],
            &[],
        )
        .await
    }

    async fn reset_two_factor_failures(&self, id: &str) -> AuthResult<()> {
        let scope = [(self.factor().id, Compare::Equal(&id))];
        _ = self
            .patch_factor(
                filter(&scope),
                &[
                    (self.factor_column(COUNT), &0_i32),
                    (self.factor_column(LOCK), &Option::<String>::None),
                ],
                &[],
            )
            .await?;
        Ok(())
    }

    async fn compare_and_swap_two_factor_backup_codes(
        &self,
        id: &str,
        expected: &str,
        replacement: &str,
    ) -> AuthResult<bool> {
        let column = self.factor_column("backup_codes");
        let scope = [
            (self.factor().id, Compare::Equal(&id)),
            (column, Compare::Equal(&expected)),
        ];
        Ok(self
            .patch_factor(filter(&scope), &[(column, &replacement)], &[])
            .await?
            .is_some())
    }
}

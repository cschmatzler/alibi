mod accounts;
mod api_keys;
mod device_codes;
mod invitations;
mod jwks;
mod members;
mod oauth;
mod organization_roles;
mod organizations;
mod passkeys;
mod scim;
mod sessions;
mod sso;
mod stripe;
mod teams;
mod transaction;
mod two_factor;
mod users;
pub(super) mod values;
mod verifications;
mod wallets;

use super::verification_layout::VerificationLayout;
use super::{MssqlComparison, MssqlConnection, MssqlDatabase, MssqlFilter, MssqlRelation, Row};
pub use accounts::MssqlAccount;
use alibi_core::{
    AuthConfig, AuthResult, AuthSchema, SessionView, UserView, VerificationView,
    config::{DatabaseIdStrategy, FindManyLimit},
    store::schema_validation::SchemaValidation,
    utils::javascript::string_to_number,
};
use std::sync::LazyLock;
use values::{Bindings, Value};

/// Default Better Auth records backed by SQL Server.
pub struct MssqlSchema;

impl AuthSchema for MssqlSchema {
    type User = UserView;
    type Session = SessionView;
    type Account = MssqlAccount;
    type Verification = VerificationView;

    fn user_from_cookie_cache(user: UserView) -> Option<UserView> {
        Some(user)
    }
}

/// Typed operations over the default SQL Server auth schema.
pub struct MssqlStore {
    config: AuthConfig,
    database: MssqlDatabase,
    schema_validation: SchemaValidation,
}

impl MssqlStore {
    #[must_use]
    pub fn new(config: AuthConfig, database: MssqlDatabase) -> Self {
        let schema_validation = SchemaValidation::with_database_identity(database.config.as_ref());
        Self {
            config,
            database,
            schema_validation,
        }
    }

    #[must_use]
    pub const fn database(&self) -> &MssqlDatabase {
        &self.database
    }

    /// Install core tables and declared fields using this store's ID strategy.
    pub async fn migrate_core(&self) -> alibi_core::AuthResult<()> {
        self.database.migrate_configured_core(&self.config).await
    }

    fn verification_layout(&self) -> VerificationLayout<'_> {
        VerificationLayout(self.config.verification.database.as_ref())
    }

    fn new_id(&self, model: &str) -> AuthResult<Option<String>> {
        let policy = &self.config.advanced.database;
        if policy.serial_ids() {
            return Ok(None);
        }
        Ok(Some(
            policy
                .generated_id(model)?
                .unwrap_or_else(|| alibi_core::utils::id::generate_id(32)),
        ))
    }

    fn bind_id(
        &self,
        insert: &mut Bindings,
        model: &str,
        supplied: Option<String>,
    ) -> AuthResult<()> {
        self.bind_id_column(insert, model, "id", supplied)
    }

    fn bind_id_column(
        &self,
        insert: &mut Bindings,
        model: &str,
        column: &str,
        supplied: Option<String>,
    ) -> AuthResult<()> {
        static UUID: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(
                r"(?i)\A[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z",
            )
            .expect("valid forced UUID pattern")
        });
        let policy = &self.config.advanced.database;
        if let Some(supplied) = supplied.filter(|id| !id.is_empty()) {
            if policy.serial_ids() {
                if let Some(number) = string_to_number(&supplied) {
                    insert.push(column, Value::number(number)?);
                }
            } else if !matches!(policy.generate_id, Some(DatabaseIdStrategy::Uuid))
                || UUID.is_match(&supplied)
            {
                insert.text(column, Some(supplied));
            }
        } else if let Some(id) = self.new_id(model)? {
            insert.text(column, Some(id));
        }
        Ok(())
    }
}

fn filter<'a>(all: &'a [(&'a str, MssqlComparison<'a>)]) -> MssqlFilter<'a> {
    MssqlFilter { all, any: &[] }
}

const fn relation(table: &str) -> MssqlRelation<'_> {
    MssqlRelation {
        table,
        schema: None,
        id: "id",
    }
}

async fn first(
    model: MssqlRelation<'_>,
    connection: &mut MssqlConnection,
    conditions: &[(&str, MssqlComparison<'_>)],
) -> AuthResult<Option<Row>> {
    Ok(model
        .find_many(connection, &[], filter(conditions), None, Some(1), None)
        .await?
        .into_iter()
        .next())
}

async fn default_page(
    store: &MssqlStore,
    model: MssqlRelation<'_>,
    connection: &mut MssqlConnection,
    fields: &[&str],
    conditions: &[(&str, MssqlComparison<'_>)],
) -> AuthResult<Vec<Row>> {
    model_page(
        model,
        connection,
        fields,
        conditions,
        store.config.advanced.database.find_many_limit(),
    )
    .await
}

async fn model_page(
    model: MssqlRelation<'_>,
    connection: &mut MssqlConnection,
    fields: &[&str],
    conditions: &[(&str, MssqlComparison<'_>)],
    limit: FindManyLimit,
) -> AuthResult<Vec<Row>> {
    match limit {
        FindManyLimit::Integer(limit) => {
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            model
                .find_many(
                    connection,
                    fields,
                    filter(conditions),
                    None,
                    Some(limit),
                    None,
                )
                .await
        }
        FindManyLimit::Number(limit) => {
            model
                .find_many_source(
                    connection,
                    fields,
                    filter(conditions),
                    None,
                    Some(limit),
                    None,
                )
                .await
        }
    }
}

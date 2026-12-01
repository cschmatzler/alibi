use super::{
    MssqlStore, filter,
    values::{Bindings, id, optional_text, optional_timestamp, required, timestamp},
};
use crate::mssql::{MssqlComparison as Compare, MssqlConnection, MssqlFilter, MssqlRelation, Row};
use alibi_core::{AuthResult, CreateJwk, Jwk, store::JwkStore};
use alibi_schema_registry::{MSSQL_JWT_SCHEMA, MSSQL_JWT_SERIAL_SCHEMA};
use async_trait::async_trait;

const MODEL: MssqlRelation<'_> = MssqlRelation {
    table: "jwks",
    schema: None,
    id: "id",
};

fn decode(row: Row) -> AuthResult<Jwk> {
    let has = |name| row.columns().iter().any(|column| column.name() == name);
    Ok(Jwk {
        id: id(&row, "id")?,
        public_key: required::<&str>(&row, "publicKey")?.to_owned(),
        private_key: required::<&str>(&row, "privateKey")?.to_owned(),
        created_at: timestamp(&row, "createdAt")?,
        expires_at: if has("expiresAt") {
            optional_timestamp(&row, "expiresAt")?
        } else {
            None
        },
        alg: if has("alg") {
            optional_text(&row, "alg")?
        } else {
            None
        },
        crv: if has("crv") {
            optional_text(&row, "crv")?
        } else {
            None
        },
    })
}

impl MssqlStore {
    /// Install the default SQL Server JWT keyring table.
    pub async fn migrate_jwt(&self) -> AuthResult<()> {
        let sql = if self.config.advanced.database.serial_ids() {
            MSSQL_JWT_SERIAL_SCHEMA
        } else {
            MSSQL_JWT_SCHEMA
        };
        self.database.apply_schema_asset(sql).await
    }

    pub(super) async fn list_jwks_on(
        &self,
        connection: &mut MssqlConnection,
    ) -> AuthResult<Vec<Jwk>> {
        let limit = self.config.advanced.database.find_many_limit().as_number();
        MODEL
            .find_many_source(
                connection,
                &[],
                MssqlFilter::default(),
                None,
                Some(limit),
                None,
            )
            .await?
            .into_iter()
            .map(decode)
            .collect()
    }

    pub(super) async fn jwk_on(
        &self,
        connection: &mut MssqlConnection,
        id: &str,
    ) -> AuthResult<Option<Jwk>> {
        let scope = [(MODEL.id, Compare::Equal(&id))];
        MODEL
            .find_many(connection, &[], filter(&scope), None, Some(1), None)
            .await?
            .pop()
            .map(decode)
            .transpose()
    }

    pub(super) async fn insert_jwk(
        &self,
        connection: &mut MssqlConnection,
        input: CreateJwk,
    ) -> AuthResult<Jwk> {
        let mut bindings = Bindings::default();
        let id = match input.id {
            Some(id) => Some(id),
            None => self.new_id(MODEL.table)?,
        };
        if id.is_some() {
            bindings.text(MODEL.id, id);
        }
        bindings.text("publicKey", Some(input.public_key));
        bindings.text("privateKey", Some(input.private_key));
        bindings.date("createdAt", input.created_at);
        if let Some(expires_at) = input.expires_at {
            bindings.date("expiresAt", expires_at);
        }
        for (column, value) in [("alg", input.alg), ("crv", input.crv)] {
            if value.is_some() {
                bindings.text(column, value);
            }
        }
        decode(MODEL.insert(connection, &bindings.parameters()).await?)
    }
}

#[async_trait]
impl JwkStore for MssqlStore {
    async fn list_jwks(&self) -> AuthResult<Vec<Jwk>> {
        self.list_jwks_on(&mut self.database.connect().await?).await
    }

    async fn get_jwk_by_id(&self, id: &str) -> AuthResult<Option<Jwk>> {
        self.jwk_on(&mut self.database.connect().await?, id).await
    }

    async fn create_jwk(&self, input: CreateJwk) -> AuthResult<Jwk> {
        self.insert_jwk(&mut self.database.connect().await?, input)
            .await
    }
}
